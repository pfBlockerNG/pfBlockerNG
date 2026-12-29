package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/internal/dnslisten/freeport"
)

// Scenario (#4451): Core keeps exiting. Given an Outpost whose Core exited twice and runs a third time, when daemon(8) restarts
// the Outpost (its TERM of Core is no crash) and the next Outpost's Core exits three more times, then the fifth exit starts safe
// mode: Core is started for DNS only, and a notice names the last exit. When the Outpost restarts again, it stays in safe mode;
// once the operator resets it (the crash file goes), Core is started again.
func TestACoreThatKeepsExitingEndsInSafeModeThroughAnOutpostRestartUntilReset(t *testing.T) {
	shortRestarts(t)
	dir := t.TempDir()
	crashes := filepath.Join(dir, "crashes")
	core := crashingCore(t, dir, 3)
	p := &fakePlatform{mode: "standalone", port: freeport.Get(t)}

	outpost := func() func() { // each a process of its own: nothing but the crash file outlives it
		return runSupervisor(t, &supervisor{core: core, pidfile: filepath.Join(dir, "core.pid"), logf: t.Logf, listeners: newTestListeners(t, p), crashFile: crashes})
	}
	stop := outpost()
	waitFor(t, func() bool { _, err := os.Stat(filepath.Join(dir, "core.pid")); return starts(dir) == 3 && err == nil })
	stop()
	if n := len(p.noticesFiled()); n != 0 {
		t.Fatalf("%d notices after two exits, want none: the budget is five", n)
	}

	stop = outpost()
	waitFor(t, func() bool { return len(p.noticesFiled()) == 1 })
	stop()
	if n := starts(dir); n != 6 {
		t.Errorf("Core started %d times, want 6: two exits before the Outpost restart and three after spend the budget", n)
	}
	if got := p.noticesFiled()[0]; !strings.Contains(got, "exit status 3") {
		t.Errorf("the safe-mode notice %q does not name Core's last exit, exit status 3", got)
	}

	stop = outpost()
	waitFor(t, func() bool { return len(p.noticesFiled()) == 2 })
	stop()
	if n := starts(dir); n != 6 {
		t.Errorf("Core started %d times, want still 6: an Outpost restarted in safe mode starts Core for DNS only", n)
	}

	if err := os.Remove(crashes); err != nil {
		t.Fatal(err)
	}
	stop = outpost()
	waitFor(t, func() bool { return starts(dir) >= 7 })
	stop()
}
