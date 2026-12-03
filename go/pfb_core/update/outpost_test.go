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
	})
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
	go func() { ran <- runNative(process.JobPrefix+"apply", lock, result, in, log, &st) }()
	select {
	case err := <-ran:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(30 * time.Second):
		// interrupt the holder and its stand-in, both this test binary, and let runNative reap the holder before failing
		self, _ := os.Executable()
		out, _ := exec.Command("pgrep", "-f", self).Output()
		for _, f := range strings.Fields(string(out)) {
			if pid, _ := strconv.Atoi(f); pid > 0 && pid != os.Getpid() {
				_ = syscall.Kill(pid, syscall.SIGKILL)
			}
		}
		select {
		case <-ran:
		case <-time.After(10 * time.Second):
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
	})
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
