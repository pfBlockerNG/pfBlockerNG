package process

import (
	"bytes"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
)

// fakeOutpost makes this test process Core with a link whose Outpost runs serve for each job request, then writes the
// outcome serve returns.
func fakeOutpost(t *testing.T, serve func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome) {
	t.Helper()
	SetLink(linktest.Outpost(t, serve, nil))
	t.Cleanup(func() { SetLink(nil) })
}

func exitCode(t *testing.T, err error) int {
	t.Helper()
	var exit *exec.ExitError
	if err == nil {
		return 0
	}
	if !errors.As(err, &exit) {
		t.Fatalf("run: %v, want an exit status", err)
	}
	return exit.ExitCode()
}

func TestAJobCommandRunsInTheOutpostWithTheCallersFilesAndItsExitStatus(t *testing.T) {
	fakeOutpost(t, func(j link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
		in, _ := io.ReadAll(files[0])
		_, _ = files[1].Write([]byte(j.Name + " " + strings.Join(j.Args, ",") + " " + string(in)))
		return link.Outcome{Exit: 3}
	})
	cmd := Command("outpost:counters", "clearip", "cleardnsbl")
	var out bytes.Buffer
	cmd.Stdin, cmd.Stdout = strings.NewReader("in"), &out
	WithLink(cmd)
	if code := exitCode(t, cmd.Run()); code != 3 {
		t.Errorf("exit = %d, want the job's 3", code)
	}
	if out.String() != "counters clearip,cleardnsbl in" {
		t.Errorf("the job saw %q, want its name, its arguments and the caller's stdin", out.String())
	}
}

func TestExtraFilesReachTheJobAsTheSameDescriptors(t *testing.T) {
	fakeOutpost(t, func(_ link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
		if len(files) != 4 {
			return link.Outcome{Exit: 1}
		}
		_, _ = files[3].Write([]byte("result"))
		return link.Outcome{}
	})
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	cmd := Command("outpost:apply")
	cmd.ExtraFiles = []*os.File{w}
	WithLink(cmd)
	err = cmd.Run()
	_ = w.Close()
	if code := exitCode(t, err); code != 0 {
		t.Fatalf("exit = %d, want the job to get stdin, stdout, stderr and fd 3 alone", code)
	}
	if b, _ := io.ReadAll(r); string(b) != "result" {
		t.Errorf("fd 3 got %q, want what the job wrote", b)
	}
}

// A PHP apply that segfaults is recorded as killed by SEGV, not as a Go runtime crash of the stand-in.
func TestAJobKilledByASignalLooksKilledByItToTheCaller(t *testing.T) {
	for _, sig := range []syscall.Signal{syscall.SIGTERM, syscall.SIGSEGV, syscall.SIGABRT, syscall.SIGUSR1} {
		fakeOutpost(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome {
			return link.Outcome{Signal: int(sig)}
		})
		cmd := Command("outpost:metrics")
		var stderr bytes.Buffer
		cmd.Stderr = &stderr
		WithLink(cmd)
		_ = cmd.Run()
		if ws := cmd.ProcessState.Sys().(syscall.WaitStatus); !ws.Signaled() || ws.Signal() != sig || stderr.Len() != 0 {
			t.Errorf("status %v, stderr %.80q; want killed by %v as the job was, and nothing written", cmd.ProcessState, stderr.String(), sig)
		}
	}
}

func TestTermToAJobCommandReachesTheJob(t *testing.T) {
	asked := make(chan struct{})
	fakeOutpost(t, func(_ link.Job, ctrl *net.UnixConn, _ []*os.File) link.Outcome {
		close(asked)
		var b [1]byte
		if _, err := io.ReadFull(ctrl, b[:]); err != nil || b[0] != link.Term {
			return link.Outcome{Exit: 1}
		}
		return link.Outcome{Exit: 7}
	})
	cmd := Command("outpost:hook", "pre", "hook_pre_a.sh")
	WithLink(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer time.AfterFunc(stuck, func() { _ = cmd.Process.Kill() }).Stop() // a TERM never passed on fails, not hangs
	recv(t, asked, "the job request never reached the Outpost")
	if err := cmd.Process.Signal(syscall.SIGTERM); err != nil {
		t.Fatal(err)
	}
	if code := exitCode(t, cmd.Wait()); code != 7 {
		t.Errorf("exit = %d, want the job's 7 after TERM", code)
	}
}

func TestARefusalIsTheCommandsStderrAndExit126(t *testing.T) {
	fakeOutpost(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome {
		return link.Outcome{Exit: 126, Err: "refused: no job is named \"x\""}
	})
	cmd := Command("outpost:x")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	WithLink(cmd)
	if code := exitCode(t, cmd.Run()); code != 126 || !strings.Contains(stderr.String(), `no job is named "x"`) {
		t.Errorf("exit %d, stderr %q; want 126 and the Outpost's reason", code, stderr.String())
	}
}

func TestTheJobGetsOnlyThePFBEntriesOfTheEnvironment(t *testing.T) {
	fakeOutpost(t, func(j link.Job, _ *net.UnixConn, files []*os.File) link.Outcome {
		_, _ = files[1].Write([]byte(strings.Join(j.Env, " ")))
		return link.Outcome{}
	})
	cmd := Command("outpost:hook", "pre", "hook_pre_a.sh")
	cmd.Env = []string{"PFB_WHEN=pre", "LD_PRELOAD=/x.so", "PATH=/bin"}
	var out bytes.Buffer
	cmd.Stdout = &out
	WithLink(cmd)
	if err := cmd.Run(); err != nil {
		t.Fatal(err)
	}
	if out.String() != "PFB_WHEN=pre" {
		t.Errorf("the job got %q, want only PFB_WHEN=pre", out.String())
	}
}

func TestAJobCommandWithoutALinkFailsSayingSo(t *testing.T) {
	cmd := Command("outpost:settings")
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	WithLink(cmd) // no link: nothing to hand over
	if code := exitCode(t, cmd.Run()); code != 127 || !strings.Contains(stderr.String(), "Outpost") {
		t.Errorf("exit %d, stderr %q; want 127 and the missing link", code, stderr.String())
	}
}

func TestAProgramIsRunAsItselfAndNeverGetsTheLink(t *testing.T) {
	fakeOutpost(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome { return link.Outcome{} })
	cmd := Command("/bin/sh", "-c", "echo $OUTPOST_LINK_FD")
	WithLink(cmd)
	if len(cmd.ExtraFiles) != 0 || cmd.Path != "/bin/sh" {
		t.Fatalf("command %q with %d extra files, want /bin/sh with none", cmd.Path, len(cmd.ExtraFiles))
	}
	if out, err := cmd.Output(); err != nil || strings.TrimSpace(string(out)) != "" {
		t.Errorf("the program saw %q, %v; want no link", out, err)
	}
}

// grandchildEnv makes this test binary, started as a pfb-core child with the link, report what its own child sees.
const grandchildEnv = "PFB_PROCESS_TEST_GRANDCHILD"

func TestAPfbCoreChildsOwnChildrenNeverGetTheLink(t *testing.T) {
	fakeOutpost(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome { return link.Outcome{} })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command(self, "-test.run=^$")
	cmd.Env = append(os.Environ(), grandchildEnv+"=1")
	WithLink(cmd)
	if out, err := cmd.Output(); err != nil || strings.TrimSpace(string(out)) != "unset" {
		t.Errorf("the child's child saw OUTPOST_LINK_FD %q, %v; want it unset", out, err)
	}
}

// PHP may leave a PFB_* variable in the environment Core starts with; only the hook job takes any, so no other job is refused.
func TestAJobOtherThanAHookSendsNoEnvironment(t *testing.T) {
	fakeOutpost(t, func(j link.Job, _ *net.UnixConn, _ []*os.File) link.Outcome { return link.Outcome{Exit: len(j.Env)} })
	cmd := Command("outpost:settings")
	cmd.Env = []string{"PFB_REENTRY_TIMEOUT=60", "PATH=/bin"}
	WithLink(cmd)
	if code := exitCode(t, cmd.Run()); code != 0 {
		t.Errorf("the settings job got %d environment entries, want none", code)
	}
}

// A stand-in started with HUP ignored, as under nohup, cannot die by it: the job's death by HUP still reads as a failure.
func TestAJobKilledByASignalTheStandInIgnoresStillFails(t *testing.T) {
	fakeOutpost(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome {
		return link.Outcome{Signal: int(syscall.SIGHUP)}
	})
	cmd := Command("outpost:apply")
	WithLink(cmd)
	// sh ignores HUP for the stand-in alone: signal.Reset would not undo an Ignore in this test process
	cmd.Args = append([]string{"sh", "-c", `trap '' HUP; exec "$0" "$@"`, cmd.Path}, cmd.Args[1:]...)
	cmd.Path = "/bin/sh"
	_ = cmd.Run()
	ws := cmd.ProcessState.Sys().(syscall.WaitStatus)
	if !(ws.Signaled() && ws.Signal() == syscall.SIGHUP) && !(!ws.Signaled() && ws.ExitStatus() == 128+int(syscall.SIGHUP)) {
		t.Errorf("status %v, want killed by HUP or exit %d", cmd.ProcessState, 128+int(syscall.SIGHUP))
	}
}
