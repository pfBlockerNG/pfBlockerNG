package main

import (
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

type jobSeen struct {
	job   link.Job
	stdin string
	files int
}

// recordJobs is a fake Outpost that records each job request and answers it with exit status code.
func recordJobs(t *testing.T, code int) (*os.File, <-chan jobSeen) {
	t.Helper()
	seen := make(chan jobSeen, 8)
	core := linktest.Outpost(t, func(j link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
		in, _ := io.ReadAll(files[0])
		seen <- jobSeen{job: j, stdin: string(in), files: len(files)}
		return link.Outcome{Exit: code}
	}, nil)
	return core, seen
}

// coreOnLinks runs Core as the Outpost's child: jobs is its job link, and closing the returned API end is the Outpost going away.
func coreOnLinks(t *testing.T, jobs *os.File, stderr io.Writer, args ...string) (api *net.UnixConn, code <-chan int) {
	t.Helper()
	api, coreAPI, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = api.Close() })
	fds := make([]string, 2)
	for i, f := range []*os.File{coreAPI, jobs} {
		fd, err := syscall.Dup(int(f.Fd())) // Core's own, which it closes
		if err != nil {
			t.Fatal(err)
		}
		fds[i] = strconv.Itoa(fd)
	}
	_ = coreAPI.Close()
	done := make(chan int, 1)
	go func() {
		done <- run(context.Background(), append([]string{"--link-fd", fds[0], "--jobs-fd", fds[1],
			"--state-dir", filepath.Join(t.TempDir(), "state")}, args...), stderr)
	}()
	return api, done
}

func nextJob(t *testing.T, seen <-chan jobSeen) jobSeen {
	t.Helper()
	select {
	case s := <-seen:
		return s
	case <-time.After(watchdog):
		t.Fatalf("STUCK: no job request reached the Outpost within the %v watchdog", watchdog)
		return jobSeen{}
	}
}

func TestCoreOnTheLinkReadsItsSettingsThroughTheOutpostsSettingsJob(t *testing.T) {
	jobs, seen := recordJobs(t, 1)
	var stderr syncBuffer
	api, code := coreOnLinks(t, jobs, &stderr, "--settings-backend-cmd", process.JobPrefix+"settings")
	s := nextJob(t, seen)
	if s.job.Name != "settings" || len(s.job.Args) != 0 || !strings.Contains(s.stdin, `"op":"read"`) {
		t.Errorf("job request %+v with stdin %q, want the settings job reading the settings", s.job, s.stdin)
	}
	_ = api.Close()
	if c := exitCode(t, code); c != 1 || !strings.Contains(stderr.String(), "cannot read the settings") {
		t.Errorf("run = %d, stderr %q; want 1 for settings the adapter refused", c, stderr.String())
	}
}

func TestTheMetricsLaneStartsTheOutpostsMetricsJob(t *testing.T) {
	core, seen := recordJobs(t, 0)
	process.SetLink(core)
	t.Cleanup(func() { process.SetLink(nil) })
	l := &lane{name: "metrics", path: process.JobPrefix + "metrics", logf: t.Logf}
	l.start()
	if s := nextJob(t, seen); s.job.Name != "metrics" || len(s.job.Args) != 0 {
		t.Errorf("job request %+v, want the metrics job", s.job)
	}
	waitFor(t, func() bool { return !l.busy.Load() })
	if l.failed.Load() {
		t.Error("the lane counted a run that exited 0 as failed")
	}
}

// pfSense starts Core with the Updater loop, whose path flags must be absolute; an Outpost job is no path and passes.
func TestCoreWithTheUpdaterLoopTakesOutpostJobsForItsPrograms(t *testing.T) {
	jobs, seen := recordJobs(t, 1)
	var stderr syncBuffer
	api, code := coreOnLinks(t, jobs, &stderr, "--settings-backend-cmd", process.JobPrefix+"settings",
		"--update-cmd", process.JobPrefix+"apply", "--update-loop", "--maintenance-cmd", process.JobPrefix+"maintenance")
	select {
	case s := <-seen:
		if s.job.Name != "settings" {
			t.Errorf("job request %+v, want the settings job", s.job)
		}
	case c := <-code:
		t.Fatalf("run = %d before asking for any job; stderr %q", c, stderr.String())
	case <-time.After(watchdog):
		t.Fatalf("STUCK: no job request within the %v watchdog; stderr %q", watchdog, stderr.String())
	}
	_ = api.Close()
	exitCode(t, code)
}
