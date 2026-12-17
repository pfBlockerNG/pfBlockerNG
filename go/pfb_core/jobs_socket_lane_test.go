package main

import (
	"fmt"
	"net"
	"os"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// GIVEN the metrics lane of a Core with --jobs-socket (#4759)
// WHEN a minute comes without an Outpost
// THEN the lane logs a reason that names the socket, and is free for the next minute
// WHEN one comes with the Outpost listening
// THEN its job starts, and Core holds no connection while the job runs. No collection runs, which could close a forgotten one.
func TestTheMetricsLaneNamesTheSocketAndHoldsNoConnection(t *testing.T) {
	defer debug.SetGCPercent(debug.SetGCPercent(-1))
	o := newSocketOutpost(t)
	process.SetSocket(o.path)
	t.Cleanup(func() { process.SetSocket("") })
	var log syncBuffer
	l := &lane{name: "metrics", path: process.JobPrefix + "metrics", logf: func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) }}
	l.start()
	if !strings.Contains(log.String(), "the metrics command outpost:metrics failed") || !strings.Contains(log.String(), o.path) {
		t.Errorf("the lane logged %q, want the failure with %s", log.String(), o.path)
	}

	asked, release := make(chan struct{}), make(chan struct{})
	outpost := linktest.Listen(t, o.path, func(link.Job, *net.UnixConn, []*os.File) link.Outcome {
		close(asked)
		<-release
		return link.Outcome{}
	}, nil)
	l.start()
	waitClosed(t, asked, "the metrics job's start")
	waitFor(t, func() bool { return outpost.Open() == 0 })
	if !l.busy.Load() {
		t.Error("the lane is free while its job runs")
	}
	close(release)
	waitFor(t, func() bool { return !l.busy.Load() })
	if l.failed.Load() {
		t.Error("the lane counts the job that succeeded as failed")
	}
}

// GIVEN the counters lane of a Core with --jobs-socket, and no Outpost (#4759)
// WHEN a day's boundary comes
// THEN Core clears nothing of its own half, and logs the failure: the next run clears both halves together.
func TestALaneThatCannotReachTheOutpostClearsNothing(t *testing.T) {
	o := newSocketOutpost(t)
	process.SetSocket(o.path)
	t.Cleanup(func() { process.SetSocket("") })
	var log syncBuffer
	cleared := 0
	l := &lane{name: "counters", path: process.JobPrefix + "counters", logf: func(f string, a ...any) { fmt.Fprintf(&log, f+"\n", a...) },
		own: func([]string) { cleared++ }}
	l.start("clearip")
	if cleared != 0 {
		t.Errorf("Core cleared its half %d times without the Outpost, want never", cleared)
	}
	if !strings.Contains(log.String(), "the counters command outpost:counters failed") || !strings.Contains(log.String(), o.path) {
		t.Errorf("the lane logged %q, want the failure with %s", log.String(), o.path)
	}
}
