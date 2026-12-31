package update

import (
	"context"
	"errors"
	"os"
	"testing"
	"time"
)

func TestGateStartAdmitsBeforeTruncatingTheLog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	logPath := dir + "/update.log"
	if err := os.WriteFile(logPath, []byte("previous-update\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(logPath+".status", 0o700); err != nil {
		t.Fatal(err)
	}
	g := New(logPath, func(ctx context.Context, req Request, log *os.File) (Result, error) {
		t.Error("the program ran after admission failed")
		return Result{}, nil
	}, nil)
	g.Admit = (&Command{Path: "/bin/true"}).Admit
	t.Cleanup(g.Stop)
	if err := g.Start(Request{Trigger: "apply"}, nil); err == nil {
		t.Fatal("hostile worker state admitted a new Update")
	}
	body, err := os.ReadFile(logPath)
	if err != nil || string(body) != "previous-update\n" {
		t.Fatalf("log = %q, %v; want the previous Update untouched", body, err)
	}
}

func TestWorkerViewUsesLocalStatusOnlyBeforeFirstPublication(t *testing.T) {
	t.Parallel()
	log := independentLog(t)
	command := &Command{Path: "/bin/true"}
	entered, release := make(chan struct{}), make(chan struct{})
	g := New(log.Name(), nil, nil)
	g.Admit = command.Admit
	g.Launch = func(context.Context, *Admission, Request, *os.File) (Result, error) {
		close(entered)
		<-release
		return Result{}, errors.New("fixture stopped before publication")
	}
	releaseOnce := func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}
	t.Cleanup(func() {
		releaseOnce()
		g.Stop()
	})
	req := Request{Trigger: "manual", Scope: "ip", Force: "none"}
	if err := g.Start(req, nil); err != nil {
		t.Fatal(err)
	}
	recv(t, entered, "local launch did not enter its prepublication window")
	g.briefHold = time.Hour // the Gate knows its own Update: its view waits for no receipt
	view, err := g.View(0, 0)
	if err != nil || !view.Running || view.Update == nil || view.Update.Trigger != req.Trigger || view.Update.Scope != req.Scope {
		t.Fatalf("local prepublication View = %+v, %v; want admitted in-memory status", view, err)
	}
	if _, err := os.Stat(log.Name() + ".status"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("fixture published worker status before the guarded View: %v", err)
	}
	restarted := New(log.Name(), nil, nil)
	restarted.briefHold = time.Nanosecond
	restarted.Admit = command.Admit
	if view, err := restarted.View(0, 0); err == nil {
		t.Fatalf("restarted Gate used another process's in-memory fallback: %+v", view)
	}
	releaseOnce()
	settle(t, g)
	if err := os.WriteFile(log.Name()+".status", []byte("{"), 0o600); err != nil {
		t.Fatal(err)
	}
	malformed := New(log.Name(), nil, nil)
	malformed.Admit = command.Admit
	if view, err := malformed.View(0, 0); err == nil {
		t.Fatalf("malformed worker status used in-memory fallback: %+v", view)
	}
}

func TestNextPrepublicationViewKeepsThePreviousTerminalReceipt(t *testing.T) {
	t.Parallel()
	log := independentLog(t)
	finished, exitCode := int64(200), 0
	if err := writeWorkerState(log.Name()+".status", workerState{
		Version: workerVersion, Nonce: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Path: "/bin/true", Request: Request{Trigger: "manual"}, StartedAt: 100,
		FinishedAt: &finished, ExitCode: &exitCode, Settled: true,
	}); err != nil {
		t.Fatal(err)
	}
	entered, release := make(chan struct{}), make(chan struct{})
	g := New(log.Name(), nil, nil)
	g.Admit = (&Command{Path: "/bin/true"}).Admit
	g.Launch = func(context.Context, *Admission, Request, *os.File) (Result, error) {
		close(entered)
		<-release
		return Result{}, errors.New("fixture stopped before publication")
	}
	releaseOnce := func() {
		select {
		case <-release:
		default:
			close(release)
		}
	}
	t.Cleanup(func() {
		releaseOnce()
		g.Stop()
	})
	if err := g.Start(Request{Trigger: "apply"}, nil); err != nil {
		t.Fatal(err)
	}
	recv(t, entered, "next launch did not enter prepublication")
	view, err := g.View(0, 0)
	if err != nil || !view.Running || view.Update == nil || view.Update.Trigger != "apply" {
		t.Fatalf("prepublication View with a previous receipt = %+v, %v", view, err)
	}
	releaseOnce()
	settle(t, g)
}

// A worker that released the lifetime lock before its completion was recorded leaves a receipt that only recovery settles:
// View reports it as ErrRecoveryRequired, so GetUpdate records it and reads the view again instead of failing (issue #4517).
func TestViewOfAnUnrecordedReleasedReceiptRequiresRecovery(t *testing.T) {
	t.Parallel()
	log := independentLog(t)
	finished, exitCode := int64(200), 0
	if err := writeWorkerState(log.Name()+".status", workerState{
		Version: workerVersion, Nonce: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Path: "/bin/true", Request: Request{Trigger: "manual"}, StartedAt: 100,
		FinishedAt: &finished, ExitCode: &exitCode,
	}); err != nil {
		t.Fatal(err)
	}
	g := New(log.Name(), nil, nil)
	g.Admit = (&Command{Path: "/bin/true"}).Admit
	if _, err := g.View(0, 0); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("View of a released, unrecorded receipt = %v, want ErrRecoveryRequired", err)
	}
}

// A worker that died before publishing completion leaves a receipt that only recovery salvages: View reports it as
// ErrRecoveryRequired, so GetUpdate records the failure and reads the view again.
func TestViewOfAnUnpublishedReleasedReceiptRequiresRecovery(t *testing.T) {
	t.Parallel()
	log := independentLog(t)
	if err := os.WriteFile(log.Name()+".status", []byte(validWorkerJSON(t)), 0o600); err != nil {
		t.Fatal(err)
	}
	g := New(log.Name(), nil, nil)
	g.Admit = (&Command{Path: "/bin/true"}).Admit
	if _, err := g.View(0, 0); !errors.Is(err, ErrRecoveryRequired) {
		t.Errorf("View of a released receipt without completion = %v, want ErrRecoveryRequired", err)
	}
}
