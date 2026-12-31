package update

import (
	"context"
	"io"
	"net"
	"os"
	"os/exec"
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

// An Update on the Outpost's link applies through the apply job: its holder keeps the lock, and the job gets the request on
// stdin, the log as stdout and stderr and the result as fd 3, never the lock.
func TestAnUpdateOnTheLinkAppliesThroughTheOutpostsApplyJob(t *testing.T) {
	type seen struct {
		job   link.Job
		stdin string
		files int
	}
	got := make(chan seen, 1)
	core := linktest.Outpost(t, func(j link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
		in, _ := io.ReadAll(files[0])
		if len(files) > 3 {
			_, _ = files[3].Write([]byte("applied"))
		}
		got <- seen{job: j, stdin: string(in), files: len(files)}
		return link.Outcome{Exit: 5}
	}, nil)
	process.SetLink(core)
	t.Cleanup(func() { process.SetLink(nil) })
	dir := t.TempDir()
	open := func(name string) *os.File {
		f, err := os.OpenFile(filepath.Join(dir, name), os.O_RDWR|os.O_CREATE, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	lock, result, in, log := open("update.lock"), open("result"), open("in"), open("log")
	if _, err := in.WriteString("request"); err != nil {
		t.Fatal(err)
	}
	if _, err := in.Seek(0, io.SeekStart); err != nil {
		t.Fatal(err)
	}
	var st workerState
	ran := make(chan error, 1)
	go func() { ran <- runNative(nil, process.JobPrefix+"apply", lock, result, in, log, &st) }()
	select {
	case err := <-ran:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		// interrupt this test's holder (a child) and its stand-in (the holder's child), then let runNative reap the holder
		children := func(pid int) []int {
			out, err := exec.Command("pgrep", "-P", strconv.Itoa(pid)).Output()
			if exit, ok := err.(*exec.ExitError); err != nil && (!ok || exit.ExitCode() != 1) { // exit 1: none
				t.Errorf("STUCK/ENVIRONMENT: could not list the children of %d: %v", pid, err)
			}
			var pids []int
			for _, f := range strings.Fields(string(out)) {
				if p, err := strconv.Atoi(f); err == nil {
					pids = append(pids, p)
				}
			}
			return pids
		}
		for _, holder := range children(os.Getpid()) {
			for _, pid := range append(children(holder), holder) {
				if err := syscall.Kill(pid, syscall.SIGKILL); err != nil && err != syscall.ESRCH {
					t.Errorf("STUCK/ENVIRONMENT: could not kill %d: %v", pid, err)
				}
			}
		}
		select {
		case <-ran:
		case <-time.After(10 * time.Second):
			t.Error("STUCK/ENVIRONMENT: the holder was not reaped")
		}
		t.Fatal("STUCK: the apply job never ended")
	}
	var s seen
	select {
	case s = <-got: // sent before the outcome, so before runNative returned
	default:
		t.Fatalf("no apply job reached the Outpost; state %+v", st)
	}
	if s.job.Name != "apply" || len(s.job.Args) != 0 || s.stdin != "request" || s.files != 4 {
		t.Errorf("job %+v with stdin %q and %d files, want apply with the request and stdin, stdout, stderr, result", s.job, s.stdin, s.files)
	}
	if st.ExitCode == nil || *st.ExitCode != 5 || st.Failure != "" {
		t.Errorf("state %+v, want the job's exit 5", st)
	}
	if b, _ := os.ReadFile(filepath.Join(dir, "result")); string(b) != "applied" {
		t.Errorf("result %q, want what the job wrote to fd 3", b)
	}
}

// The Update's worker runs the apply job too: Core hands the link to the worker it launches.
func TestALaunchedWorkerOnTheLinkRunsTheApplyJob(t *testing.T) {
	got := make(chan string, 1)
	core := linktest.Outpost(t, func(j link.Job, _ *net.UnixConn, _ []*os.File) link.Outcome {
		got <- j.Name
		return link.Outcome{}
	}, nil)
	process.SetLink(core)
	t.Cleanup(func() { process.SetLink(nil) })
	command := &Command{Path: process.JobPrefix + "apply"}
	log := newLog(t)
	lease, err := command.Admit(log.Name())
	if err != nil {
		t.Fatal(err)
	}
	launched := make(chan struct{})
	go func() {
		defer close(launched)
		_, _ = lease.Launch(context.Background(), command, Request{Trigger: "apply"}, log)
	}()
	select {
	case name := <-got:
		if name != "apply" {
			t.Errorf("the worker asked for %q, want the apply job", name)
		}
	case <-time.After(30 * time.Second):
		t.Fatal("STUCK: the launched worker never reached the Outpost")
	}
	select { // the worker writes its status into the test's folder before it exits
	case <-launched:
	case <-time.After(30 * time.Second):
		t.Fatal("STUCK: the launched worker never ended")
	}
}

// Scenario (#4451): the Outpost starts safe mode while an Update's worker waits on its apply job. The Outpost hangs up its end
// of the link, and the worker stops at once instead of waiting on a job that is no longer answered.
func TestAWorkerStopsWhenTheOutpostHangsUpItsLink(t *testing.T) {
	outpost, core, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = core.Close(); _ = outpost.Close() })
	asked := make(chan *net.UnixConn, 1)
	go func() {
		j, ctrl, files, err := link.ReadJob(outpost)
		for _, f := range files {
			_ = f.Close()
		}
		if err == nil && j.Name == "apply" {
			asked <- ctrl // held unanswered: the apply never ends on its own
		}
	}()
	process.SetLink(core)
	t.Cleanup(func() { process.SetLink(nil) })
	command := &Command{Path: process.JobPrefix + "apply"}
	log := newLog(t)
	lease, err := command.Admit(log.Name())
	if err != nil {
		t.Fatal(err)
	}
	launched := make(chan error, 1)
	reaped := make(chan struct{})
	go func() {
		defer close(reaped)
		_, err := lease.Launch(context.Background(), command, Request{Trigger: "apply"}, log)
		launched <- err
	}()
	// registered first, so it runs after ctrl's close below has released a worker still waiting on it
	t.Cleanup(func() {
		select {
		case <-reaped:
		case <-time.After(30 * time.Second):
			t.Error("STUCK: the worker was not reaped")
		}
	})
	select {
	case ctrl := <-asked:
		t.Cleanup(func() { _ = ctrl.Close() }) // releases a stand-in still waiting on it
	case <-time.After(30 * time.Second):
		t.Fatal("STUCK: the worker never asked for the apply job")
	}
	_ = outpost.Close()
	select {
	case err := <-launched:
		if err == nil {
			t.Error("the Update succeeded, want it interrupted by the worker's stop")
		}
	case <-time.After(30 * time.Second):
		t.Fatal("STUCK: the worker kept running after the Outpost hung up its link")
	}
}
