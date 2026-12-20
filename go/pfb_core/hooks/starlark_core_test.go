//go:build linux || freebsd

package hooks_test

// A .star hook runs in Core on the Outpost's link too, on every platform (#5107): the Outpost gets no job for it.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks/hookstest"
)

// Scenario: an Update on the Outpost's link with a hook of each kind. Core runs the Starlark one, with its context, in its
// place in the list; the shell and the Python one are the Outpost's hook jobs, as before.
func TestAStarlarkHookRunsInCoreAndOnlyTheOthersAreTheOutpostsJobs(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	jobs := make(chan string, 8)
	onLink(t, func(j link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
		jobs <- j.Name + " " + strings.Join(j.Args, " ")
		_, _ = files[1].Write([]byte("by the outpost\n"))
		return link.Outcome{}
	})
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hook_pre_b.star"), "def hook(ctx):\n    print(\"in core, \" + ctx[\"trigger\"])\n", 0o644)
	var log, errs bytes.Buffer
	cut := hooks.Runner{Dir: dir, Log: &log, Errors: &errs, Grace: time.Second}.Run(context.Background(), "pre",
		pre("hook_pre_a.sh", "hook_pre_b.star", "hook_pre_c.py"), hooks.Context{Vars: map[string]string{"TRIGGER": "cron"}})
	close(jobs)
	var got []string
	for j := range jobs {
		got = append(got, j)
	}
	if want := []string{"hook pre hook_pre_a.sh", "hook pre hook_pre_c.py"}; !slices.Equal(got, want) {
		t.Errorf("the Outpost's jobs = %q, want %q", got, want)
	}
	const head = "\n[ pfB Hook ] pre "
	want := head + "#0 (hook_pre_a.sh, timeout 60s)\nby the outpost\n[ pfB Hook ] pre #0 completed\n" +
		head + "#1 (hook_pre_b.star, timeout 60s)\nin core, cron\n[ pfB Hook ] pre #1 completed\n" +
		head + "#2 (hook_pre_c.py, timeout 60s)\nby the outpost\n[ pfB Hook ] pre #2 completed\n"
	if cut || log.String() != want || errs.Len() != 0 {
		t.Errorf("cut %v, errors %q, log\n%q\nwant\n%q", cut, errs.String(), log.String(), want)
	}
}

// awaitLine waits for a line in f, a FIFO of fifo's.
func awaitLine(t *testing.T, what string, f *os.File) {
	t.Helper()
	_ = f.SetReadDeadline(time.Now().Add(hang))
	if _, err := f.Read(make([]byte, 8)); err != nil {
		t.Fatalf("hung: %s: %v", what, err)
	}
}

// Core judges a .star hook's file itself, as the Outpost does the others' (hookfile.Vet): one it does not run is skipped with
// the reason, and so is every one while Core was given no folder, whatever its working directory holds.
func TestAStarlarkHookCoreDoesNotRunIsSkippedWithItsReason(t *testing.T) {
	onLink(t, func(j link.Job, _ *net.UnixConn, _ []*os.File) link.Outcome {
		t.Errorf("the Outpost got the job %s %q", j.Name, j.Args)
		return link.Outcome{}
	})
	dir := t.TempDir()
	t.Chdir(dir)
	writeFile(t, filepath.Join(dir, "hook_pre_a.star"), "def hook(ctx):\n    print(\"ran\")\n", 0o644)
	outside := filepath.Join(t.TempDir(), "hook_pre_out.star")
	writeFile(t, outside, "def hook(ctx):\n    print(\"ran\")\n", 0o644)
	if err := os.Symlink(outside, filepath.Join(dir, "hook_pre_out.star")); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ name, dir, script, why string }{
		{"no folder", "", "hook_pre_a.star", "cannot run: Core was given no folder of Starlark hooks"},
		{"missing", dir, "hook_pre_gone.star", "not a valid file in " + dir},
		{"a symlink leading out of the folder", dir, "hook_pre_out.star", "not a valid file in " + dir},
		{"a path", dir, "../hook_pre_a.star", "not a valid file in " + dir},
	} {
		var log, errs bytes.Buffer
		hooks.Runner{Dir: c.dir, Log: &log, Errors: &errs, Grace: time.Second}.Run(context.Background(), "pre", pre(c.script), hooks.Context{})
		if want := "[ pfB Hook ] pre #0 script '" + c.script + "' " + c.why + "; skipping\n"; log.String() != want || errs.String() != want {
			t.Errorf("%s: log %q, errors %q; want %q in both", c.name, log.String(), errs.String(), want)
		}
	}
}

// Scenario: a .star hook on the link reaches its timeout, or its run is cancelled, while a program of its run() runs. The
// program holds a FIFO open for writing, so the FIFO's reader gets EOF only once it is dead.
func TestAStarlarkHookOnTheLinkEndsWithWhatItRuns(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	onLink(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome { return link.Outcome{} })
	for _, c := range []struct {
		name    string
		timeout int64
		cancel  bool
		want    string
	}{
		{"timeout", 1, false, "[ pfB Hook ] pre #0 TIMED OUT after 1s (killed); continuing\n"},
		{"cancel", 3600, true, "[ pfB Hook ] pre run cancelled; 0 enabled hooks did not run\n"},
	} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			held := fifo(t, filepath.Join(dir, "held"))
			started := fifo(t, filepath.Join(dir, "started"))
			writeFile(t, filepath.Join(dir, "hook_pre_t.star"), fmt.Sprintf(`
def hook(ctx):
    run(["/bin/sh", "-c", "trap '' TERM; exec 3> %[1]s/held; echo go > %[1]s/started; while :; do /bin/sleep 1; done"], timeout = 3600)
`, dir), 0o644)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			var log bytes.Buffer
			done := make(chan bool, 1)
			go func() {
				done <- hooks.Runner{Dir: dir, Log: &log, Grace: time.Second}.Run(ctx, "pre",
					[]hooks.Hook{{When: "pre", Script: "hook_pre_t.star", Enabled: true, Timeout: c.timeout}}, hooks.Context{})
			}()
			awaitLine(t, "the program to start", started)
			reader, err := os.OpenFile(held.Name(), os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			_ = held.Close() // the program alone holds its writing end now
			if c.cancel {
				cancel()
			}
			var cut bool
			select {
			case cut = <-done:
			case <-time.After(hang):
				t.Fatal("STUCK: the run did not return")
			}
			_ = reader.SetReadDeadline(time.Now().Add(hang))
			if _, err := io.ReadAll(reader); err != nil {
				t.Errorf("the program outlives its hook: %v", err)
			}
			if cut != c.cancel || !strings.HasSuffix(log.String(), c.want) {
				t.Errorf("cut %v, log %q; want cut %v and %q at the end", cut, log.String(), c.cancel, c.want)
			}
		})
	}
}

// A .star hook keeps its caller's lock (Runner.Hold) until it ends, so that a caller killed while it runs does not free the
// lock early; no program it runs gets the lock, which a service it leaves running would keep.
func TestAStarlarkHookKeepsTheCallersLockAndItsProgramsDoNot(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	onLink(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome { return link.Outcome{} })
	dir := t.TempDir()
	started, goOn := fifo(t, filepath.Join(dir, "started")), fifo(t, filepath.Join(dir, "go"))
	writeFile(t, filepath.Join(dir, "hook_pre_t.star"), fmt.Sprintf(`
def hook(ctx):
    r = run(["/bin/sh", "-c", "for fd in 3 4 5 6 7 8 9; do ( : >&$fd ) 2>/dev/null && echo open $fd; done; echo go > %[1]s/started; read _ < %[1]s/go"])
    print("fds=%%r" %% r["output"])
`, dir), 0o644)
	path := filepath.Join(dir, "lock")
	lock, err := os.Create(path)
	if err != nil {
		t.Fatal(err)
	}
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		t.Fatal(err)
	}
	free := func() bool {
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err != nil && !errors.Is(err, syscall.EWOULDBLOCK) {
			t.Fatal(err)
		}
		return err == nil
	}
	null, err := os.Open(os.DevNull)
	if err != nil {
		t.Fatal(err)
	}
	defer null.Close()
	defer lock.Close()
	held := int(lock.Fd())
	var log bytes.Buffer
	done := start(context.Background(), hooks.Runner{Dir: dir, Log: &log, Grace: time.Second, Hold: lock}, pre("hook_pre_t.star"), hooks.Context{})
	awaitLine(t, "the hook to start", started)
	if err := unix.Dup2(int(null.Fd()), held); err != nil { // the caller no longer has the lock, as after its death; Close would race with the runner
		t.Fatal(err)
	}
	if free() {
		t.Error("the lock is free while the hook runs")
	}
	release(t, goOn)
	finished(t, done)
	if !free() {
		t.Error("the lock is held after the hook ended")
	}
	if !strings.Contains(log.String(), `fds=""`) {
		t.Errorf("log %q: a program of the hook got a descriptor", log.String())
	}
}

// Scenario: an Update's worker is KILLed with a .star hook running: its whole process group when the Outpost goes away
// (process.OnHangup in update.runWorker), or it alone, as by the out-of-memory killer. The hook and its program die with the
// worker, and the Update lock is free: nobody is left to enforce the hook's timeout.
func TestAStarlarkHookDiesWithItsWorker(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	const worker = "HOOKS_TEST_WORKER"
	if dir := os.Getenv(worker); dir != "" {
		lock, err := os.Open(filepath.Join(dir, "lock"))
		if err != nil {
			t.Fatal(err)
		}
		if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
			t.Fatal(err)
		}
		hooks.Runner{Dir: dir, Log: io.Discard, Grace: time.Second, Hold: lock}.Run(context.Background(), "pre", pre("hook_pre_t.star"), hooks.Context{})
		return
	}
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		name   string
		target int // what of the worker's pid is killed: 1 the process, -1 its group
	}{{"its group", -1}, {"alone", 1}} {
		t.Run(c.name, func(t *testing.T) {
			dir := t.TempDir()
			held, started := fifo(t, filepath.Join(dir, "held")), fifo(t, filepath.Join(dir, "started"))
			writeFile(t, filepath.Join(dir, "lock"), "", 0o644)
			writeFile(t, filepath.Join(dir, "hook_pre_t.star"), fmt.Sprintf(`
def hook(ctx):
    run(["/bin/sh", "-c", "exec 3> %[1]s/held; echo go > %[1]s/started; exec sleep 120"], timeout = 120)
`, dir), 0o644)
			cmd := exec.Command(self, "-test.run=^TestAStarlarkHookDiesWithItsWorker$")
			cmd.Env = append(os.Environ(), worker+"="+dir)
			cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true} // as the Update's worker
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			awaitLine(t, "the program to start", started)
			reader, err := os.OpenFile(held.Name(), os.O_RDONLY|syscall.O_NONBLOCK, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer reader.Close()
			_ = held.Close() // the program alone holds its writing end now
			if err := syscall.Kill(c.target*cmd.Process.Pid, syscall.SIGKILL); err != nil {
				t.Fatal(err)
			}
			_ = cmd.Wait()
			_ = reader.SetReadDeadline(time.Now().Add(hang))
			if _, err := io.ReadAll(reader); err != nil {
				t.Errorf("the program outlives the worker: %v", err)
			}
			await(t, "the Update lock is held after the worker's death", func() bool {
				lock, err := os.Open(filepath.Join(dir, "lock"))
				if err != nil {
					t.Fatal(err)
				}
				defer lock.Close()
				return syscall.Flock(int(lock.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) == nil
			})
		})
	}
}

// WHEN a .star hook's process cannot be started, here for a context value longer than exec takes, THEN the log says why.
func TestAStarlarkHookThatCannotStartIsLoggedWithTheReason(t *testing.T) {
	if hookstest.AsUser(t) {
		return
	}
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "hook_pre_t.star"), "def hook(ctx):\n    print(\"ran\")\n", 0o644)
	var log bytes.Buffer
	hooks.Runner{Dir: dir, Log: &log, Grace: time.Second}.Run(context.Background(), "pre", pre("hook_pre_t.star"),
		hooks.Context{Vars: map[string]string{"LONG": strings.Repeat("x", 1<<20)}})
	if want := ": argument list too long\n[ pfB Hook ] pre #0 exited non-zero [ 126 ]; continuing\n"; !strings.HasSuffix(log.String(), want) {
		t.Errorf("log %q, want %q at its end", log.String(), want)
	}
}
