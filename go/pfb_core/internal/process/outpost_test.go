package process

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
)

// fakeOutpost makes this test process Core with a link whose Outpost runs serve for each job request, then writes the
// outcome serve returns.
func fakeOutpost(t *testing.T, serve func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome) {
	t.Helper()
	outpost, core, err := link.Pair()
	if err != nil {
		t.Fatal(err)
	}
	SetLink(core)
	t.Cleanup(func() { SetLink(nil); _ = core.Close(); _ = outpost.Close() })
	go func() {
		for {
			j, ctrl, files, err := link.ReadJob(outpost)
			if err != nil {
				return
			}
			go func() {
				defer ctrl.Close()
				o := serve(j, ctrl, files)
				for _, f := range files {
					_ = f.Close()
				}
				_ = json.NewEncoder(ctrl).Encode(o)
			}()
		}
	}()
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

func TestAJobKilledByASignalLooksKilledByItToTheCaller(t *testing.T) {
	fakeOutpost(t, func(link.Job, *net.UnixConn, []*os.File) link.Outcome {
		return link.Outcome{Signal: int(syscall.SIGTERM)}
	})
	cmd := Command("outpost:metrics")
	WithLink(cmd)
	_ = cmd.Run()
	if ws := cmd.ProcessState.Sys().(syscall.WaitStatus); !ws.Signaled() || ws.Signal() != syscall.SIGTERM {
		t.Errorf("status %v, want killed by TERM as the job was", cmd.ProcessState)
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
	cmd := Command("outpost:hook", "hook_pre_a.sh")
	WithLink(cmd)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	<-asked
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
	cmd := Command("outpost:hook", "hook_pre_a.sh")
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
