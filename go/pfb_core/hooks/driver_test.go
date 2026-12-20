//go:build linux || freebsd

package hooks_test

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link"
	"github.com/pfBlockerNG/pfBlockerNG/go/internal/link/linktest"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/hooks"
	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// onLink runs serve as the Outpost of this process until the test ends.
func onLink(t *testing.T, serve func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome) {
	t.Helper()
	process.SetLink(linktest.Outpost(t, serve, nil))
	t.Cleanup(func() { process.SetLink(nil) })
}

// answer writes o on ctrl as the Outpost's outcome; the one the fake writes after it is never read.
func answer(ctrl *net.UnixConn, o map[string]any) link.Outcome {
	_ = json.NewEncoder(ctrl).Encode(o)
	return link.Outcome{}
}

// On the Outpost's link Core judges the file of no shell or Python hook (#4452): it sends the fire point and the name, whatever it can see of the
// file, logs the reason the Outpost gives for a hook it skipped, and runs the next one. With or without a lock to keep (Runner.Hold).
func TestOnTheLinkTheOutpostJudgesTheHookAndCoreLogsItsVerdict(t *testing.T) {
	got := make(chan []string, 8)
	onLink(t, func(j link.Job, ctrl *net.UnixConn, files []*os.File) link.Outcome {
		got <- j.Args
		if len(files) != 3 { // a service the hook leaves running would keep the skip pipe or the lock it was given
			t.Errorf("the hook job %q got %d descriptors, want its stdin, stdout and stderr alone", j.Args, len(files))
		}
		switch j.Args[len(j.Args)-1] {
		case "hook_pre_gone.sh":
			return answer(ctrl, map[string]any{"exit": 126, "skipped": "not a valid file in /the/drivers/folder"})
		case "hook_pre_py.py":
			return answer(ctrl, map[string]any{"exit": 126, "skipped": "names interpreter '/x/python3', which does not exist"})
		case "hook_pre_noexec.sh":
			return link.Outcome{Exit: 126, Err: "fork/exec: permission denied"}
		}
		_, _ = files[1].Write([]byte("ran\n"))
		return link.Outcome{}
	})
	hold, err := os.Create(filepath.Join(t.TempDir(), "hold.lock"))
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close()
	const head = "\n[ pfB Hook ] pre "
	skips := "[ pfB Hook ] pre #0 script 'hook_pre_gone.sh' not a valid file in /the/drivers/folder; skipping\n"
	skipped := "[ pfB Hook ] pre #1 script 'hook_pre_py.py' names interpreter '/x/python3', which does not exist; skipping\n"
	failed := "[ pfB Hook ] pre #2 exited non-zero [ 126 ]; continuing\n"
	want := head + "#0 (hook_pre_gone.sh, timeout 60s)\n" + skips +
		head + "#1 (hook_pre_py.py, timeout 60s)\n" + skipped +
		head + "#2 (hook_pre_noexec.sh, timeout 60s)\npfb-core: the hook job: fork/exec: permission denied\n" + failed +
		head + "#3 (hook_pre_ok.sh, timeout 60s)\nran\n[ pfB Hook ] pre #3 completed\n"
	for _, h := range []*os.File{nil, hold} {
		var log, errs bytes.Buffer
		cut := hooks.Runner{Log: &log, Errors: &errs, Grace: time.Second, Hold: h}.Run(context.Background(), "pre",
			pre("hook_pre_gone.sh", "hook_pre_py.py", "hook_pre_noexec.sh", "hook_pre_ok.sh"), hooks.Context{})
		if cut || log.String() != want {
			t.Errorf("hold %v: cut %v, log\n%q\nwant\n%q", h != nil, cut, log.String(), want)
		}
		if errs.String() != skips+skipped+failed {
			t.Errorf("hold %v: error log %q, want the two skips and the failure", h != nil, errs.String())
		}
		for _, name := range []string{"hook_pre_gone.sh", "hook_pre_py.py", "hook_pre_noexec.sh", "hook_pre_ok.sh"} {
			select {
			case args := <-got:
				if !slices.Equal(args, []string{"pre", name}) {
					t.Errorf("hold %v: the hook job got %q, want the fire point and %s", h != nil, args, name)
				}
			default:
				t.Errorf("hold %v: no hook job for %s reached the Outpost", h != nil, name)
			}
		}
	}
}

// A run cancelled while the Outpost runs a hook TERMs that hook, and no further hook starts.
func TestACancelledRunOnTheLinkTermsTheHookAndStartsNoOther(t *testing.T) {
	started, jobs := make(chan struct{}), make(chan string, 2)
	onLink(t, func(j link.Job, ctrl *net.UnixConn, _ []*os.File) link.Outcome {
		jobs <- j.Args[len(j.Args)-1]
		close(started)
		var b [1]byte
		if _, err := ctrl.Read(b[:]); err != nil || b[0] != link.Term {
			t.Errorf("the hook job was sent %q, %v; want TERM", b, err)
		}
		return link.Outcome{Signal: 15}
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var log bytes.Buffer
	done := make(chan bool, 1)
	go func() {
		done <- hooks.Runner{Log: &log, Grace: hang}.Run(ctx, "pre", pre("hook_pre_a.sh", "hook_pre_b.sh"), hooks.Context{})
	}()
	select {
	case <-started:
	case <-done:
		t.Fatalf("the run ended before its hook reached the Outpost; log %q", log.String())
	case <-time.After(hang):
		t.Fatal("STUCK: no hook job reached the Outpost")
	}
	cancel()
	select {
	case cut := <-done:
		want := "\n[ pfB Hook ] pre #0 (hook_pre_a.sh, timeout 60s)\n[ pfB Hook ] pre run cancelled; 1 enabled hook did not run\n"
		if !cut || log.String() != want {
			t.Errorf("cut %v, log %q; want cut and %q", cut, log.String(), want)
		}
	case <-time.After(2 * hang):
		t.Fatal("STUCK: the cancelled run did not return")
	}
	if len(jobs) != 1 {
		t.Errorf("%d hook jobs reached the Outpost, want only the first", len(jobs))
	}
}
