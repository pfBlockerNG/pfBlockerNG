package update

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Scenario (#4986): a panic of what starts or records an Update fails that Update, and the next one starts.
func TestAnUpdateThatPanicsFailsAndTheNextOneStarts(t *testing.T) {
	t.Parallel()
	bad := true
	var ends []error
	g := newGate(t, func(context.Context, Request, *os.File) (Result, error) {
		if bad {
			panic("boom")
		}
		return Result{}, nil
	}, func(_ Request, _ Result, err error) {
		ends = append(ends, err)
	})
	if err := g.Start(Request{Trigger: "manual"}, nil); err != nil {
		t.Fatal(err)
	}
	settle(t, g)
	if v := mustView(t, g, 0, 0); v.Running || v.Update.Result != "failed" {
		t.Errorf("View = %s, want an Update that failed", jsonOf(t, v))
	} else if !strings.Contains(v.Log, "boom") {
		t.Errorf("the Update's log %q does not say why", v.Log)
	}
	if len(ends) != 1 || ends[0] == nil || !strings.Contains(ends[0].Error(), "boom") {
		t.Errorf("the end hook got %v, want the panic once", ends)
	}
	func() {
		defer func() {
			if recover() == nil {
				t.Error("the commit did not panic: this test checks nothing")
			}
		}()
		_ = g.Start(Request{Trigger: "manual"}, func() (map[string]int64, error) { panic("boom") })
	}()
	bad = false
	if err := g.Start(Request{Trigger: "manual"}, nil); err != nil {
		t.Fatalf("the next Update is refused: %v", err)
	}
	settle(t, g)
	if v := mustView(t, g, 0, 0); v.Update.Result != "success" {
		t.Errorf("View = %s, want an Update that succeeded", jsonOf(t, v))
	}
}

// Scenario (#4986): a Hold whose admission panics fails, and the next one runs.
func TestAHoldWhoseAdmissionPanicsLeavesTheGateFree(t *testing.T) {
	t.Parallel()
	g := New(filepath.Join(t.TempDir(), "update.log"), nil, nil) // newGate's Stop would wait for what stayed locked
	g.Admit = func(string) (*Admission, error) { panic("boom") }
	func() {
		defer func() { _ = recover() }() // where it panics on, the Hold after it shows what it left locked
		if err := g.Hold(func() error { return nil }); err == nil || !strings.Contains(err.Error(), "boom") {
			t.Errorf("Hold = %v, want the panic", err)
		}
	}()
	g.Admit = nil
	held := make(chan error, 1)
	go func() { held <- g.Hold(func() error { return nil }) }()
	select {
	case err := <-held:
		if err != nil {
			t.Errorf("the next Hold = %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("STUCK: the next Hold waits for ever")
	}
}
