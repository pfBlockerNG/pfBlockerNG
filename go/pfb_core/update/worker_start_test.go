package update

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/internal/process"
)

// GIVEN a Core that reaches its Outpost at a socket nobody listens on (#4759)
// WHEN an Update's worker cannot start
// THEN the receipt Core settles names why, not an interrupted worker.
func TestAWorkerThatCannotStartLeavesItsReasonInTheReceipt(t *testing.T) {
	socket := filepath.Join(t.TempDir(), "jobs.sock")
	process.SetSocket(socket)
	t.Cleanup(func() { process.SetSocket("") })
	log := independentLog(t)
	c := &Command{Path: process.JobPrefix + "apply"}
	a, err := c.Admit(log.Name())
	if err != nil {
		t.Fatal(err)
	}
	_, err = a.Launch(context.Background(), c, Request{Trigger: "manual"}, log)
	a.Close()
	if err == nil {
		t.Fatal("the worker started without its Outpost")
	}
	var settled error
	if err := Recover(log.Name(), func(_ int64, _ map[string]int64, _ Result, runErr error) error {
		settled = runErr
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	if settled == nil || !strings.Contains(settled.Error(), "the worker could not start") || !strings.Contains(settled.Error(), socket) {
		t.Errorf("the Update was settled as %v, want the start failure naming %s", settled, socket)
	}
}
