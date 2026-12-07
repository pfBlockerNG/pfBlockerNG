package main

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Scenario (#4451): the budget is five of Core's exits within ten minutes. Given four exits a minute apart, a fifth inside the
// first's ten minutes spends it; a fifth once the first has left the window does not.
func TestTheCrashBudgetCountsOnlyTheExitsWithinItsWindow(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	four := func() *crashes {
		c := &crashes{}
		for i := range 4 {
			if c.exited(t0.Add(time.Duration(i)*time.Minute), "exit status 3") {
				t.Fatalf("the budget was spent at exit %d of 4", i+1)
			}
		}
		return c
	}
	if c := four(); !c.exited(t0.Add(10*time.Minute-time.Second), "exit status 7") || c.Safe == 0 || c.Last != "exit status 7" {
		t.Errorf("a fifth exit inside the window left %+v, want safe mode naming the last exit", *c)
	}
	if c := four(); c.exited(t0.Add(10*time.Minute+time.Second), "exit status 7") || c.Safe != 0 {
		t.Errorf("a fifth exit once the first left the window left %+v, want no safe mode", *c)
	}
}

// A crash file that cannot be decoded is reported and counts no exit: Core is started.
func TestACrashFileThatCannotBeReadCountsNoExit(t *testing.T) {
	path := filepath.Join(t.TempDir(), "crashes")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	c, err := loadCrashes(path)
	if err == nil || c.Safe != 0 || len(c.Exits) != 0 {
		t.Errorf("loadCrashes of a garbled file = %+v, %v; want an error and no exit counted", c, err)
	}
}

// A Core that exits every 150 s spends the budget: its fifth exit lands ten minutes after its first, still within them.
func TestAFifthExitTenMinutesAfterTheFirstSpendsTheBudget(t *testing.T) {
	t0 := time.Unix(1_800_000_000, 0)
	c := &crashes{}
	for i := range 5 {
		c.exited(t0.Add(time.Duration(i)*150*time.Second), "exit status 3")
	}
	if c.Safe == 0 {
		t.Errorf("five exits 150 s apart left %+v, want safe mode", *c)
	}
}
